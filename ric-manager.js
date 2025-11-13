#!/usr/bin/env node

import { createClient } from '@supabase/supabase-js';
import { program } from 'commander';
import dotenv from 'dotenv';
import chalk from 'chalk';
import ora from 'ora';

dotenv.config();

const supabase = createClient(
  process.env.SUPABASE_URL || '',
  process.env.SUPABASE_ANON_KEY || ''
);

program
  .name('ric-manager')
  .description('Manage RIC images in the registry')
  .version('1.0.0');

// Add image command
program
  .command('add')
  .description('Add a new image to the registry')
  .requiredOption('-n, --name <name>', 'Image name (e.g., node-20)')
  .requiredOption('-r, --ric <path>', 'RIC image path (e.g., ric.root.io/node:20)')
  .requiredOption('-u, --upstream <path>', 'Upstream image path (e.g., node:20)')
  .option('-t, --type <type>', 'Image type', 'custom')
  .action(async (options) => {
    const spinner = ora('Adding image to registry...').start();
    
    try {
      const { data, error } = await supabase
        .from('image_registry')
        .insert({
          image_name: options.name,
          ric_image: options.ric,
          upstream_image: options.upstream,
          image_type: options.type,
          is_active: true
        })
        .select()
        .single();

      if (error) throw error;

      spinner.succeed(chalk.green(`✓ Added ${options.name} to registry`));
      console.log(chalk.gray(`  RIC: ${options.ric}`));
      console.log(chalk.gray(`  Upstream: ${options.upstream}`));
      console.log(chalk.gray(`  ID: ${data.id}`));
    } catch (error) {
      spinner.fail(chalk.red(`Failed to add image: ${error.message}`));
      process.exit(1);
    }
  });

// List images command
program
  .command('list')
  .description('List all images in the registry')
  .option('-a, --all', 'Include inactive images')
  .action(async (options) => {
    const spinner = ora('Fetching images...').start();
    
    try {
      let query = supabase.from('image_registry').select('*');
      
      if (!options.all) {
        query = query.eq('is_active', true);
      }
      
      const { data, error } = await query.order('image_name');
      
      if (error) throw error;

      spinner.stop();
      
      console.log(chalk.bold('\n📦 Image Registry\n'));
      
      if (data.length === 0) {
        console.log(chalk.gray('No images found'));
        return;
      }

      data.forEach(image => {
        const status = image.is_active ? chalk.green('✓') : chalk.red('✗');
        console.log(`${status} ${chalk.bold(image.image_name)} (${image.image_type})`);
        console.log(chalk.gray(`  RIC: ${image.ric_image}`));
        console.log(chalk.gray(`  Upstream: ${image.upstream_image}`));
        console.log('');
      });
      
      console.log(chalk.gray(`Total: ${data.length} images`));
    } catch (error) {
      spinner.fail(chalk.red(`Failed to list images: ${error.message}`));
      process.exit(1);
    }
  });

// Remove image command
program
  .command('remove')
  .description('Remove an image from the registry')
  .requiredOption('-n, --name <name>', 'Image name to remove')
  .option('-f, --force', 'Hard delete instead of deactivate')
  .action(async (options) => {
    const spinner = ora(`Removing ${options.name}...`).start();
    
    try {
      if (options.force) {
        // Hard delete
        const { error } = await supabase
          .from('image_registry')
          .delete()
          .eq('image_name', options.name);
        
        if (error) throw error;
        spinner.succeed(chalk.green(`✓ Deleted ${options.name}`));
      } else {
        // Soft delete (deactivate)
        const { error } = await supabase
          .from('image_registry')
          .update({ is_active: false })
          .eq('image_name', options.name);
        
        if (error) throw error;
        spinner.succeed(chalk.green(`✓ Deactivated ${options.name}`));
      }
    } catch (error) {
      spinner.fail(chalk.red(`Failed to remove image: ${error.message}`));
      process.exit(1);
    }
  });

// Update image command
program
  .command('update')
  .description('Update an image in the registry')
  .requiredOption('-n, --name <name>', 'Image name to update')
  .option('-r, --ric <path>', 'New RIC image path')
  .option('-u, --upstream <path>', 'New upstream image path')
  .option('-t, --type <type>', 'New image type')
  .option('--activate', 'Activate the image')
  .option('--deactivate', 'Deactivate the image')
  .action(async (options) => {
    const spinner = ora(`Updating ${options.name}...`).start();
    
    try {
      const updates = {};
      
      if (options.ric) updates.ric_image = options.ric;
      if (options.upstream) updates.upstream_image = options.upstream;
      if (options.type) updates.image_type = options.type;
      if (options.activate) updates.is_active = true;
      if (options.deactivate) updates.is_active = false;
      
      const { data, error } = await supabase
        .from('image_registry')
        .update(updates)
        .eq('image_name', options.name)
        .select()
        .single();
      
      if (error) throw error;
      
      spinner.succeed(chalk.green(`✓ Updated ${options.name}`));
      console.log(chalk.gray(`  RIC: ${data.ric_image}`));
      console.log(chalk.gray(`  Upstream: ${data.upstream_image}`));
      console.log(chalk.gray(`  Active: ${data.is_active}`));
    } catch (error) {
      spinner.fail(chalk.red(`Failed to update image: ${error.message}`));
      process.exit(1);
    }
  });

// Test scan command
program
  .command('test')
  .description('Test scanning a specific image')
  .requiredOption('-n, --name <name>', 'Image name to test')
  .option('-s, --simulate', 'Simulate RIC results')
  .action(async (options) => {
    console.log(chalk.bold(`\n🧪 Testing ${options.name}\n`));
    
    try {
      // Get image from registry
      const { data: image, error } = await supabase
        .from('image_registry')
        .select('*')
        .eq('image_name', options.name)
        .single();
      
      if (error) throw error;
      
      console.log(chalk.gray('Testing upstream:'), image.upstream_image);
      console.log(chalk.gray('Testing RIC:'), image.ric_image);
      
      if (options.simulate) {
        console.log(chalk.yellow('\n⚠ Running in simulation mode\n'));
      }
      
      // Import and run scanner for this image
      const { exec } = await import('child_process');
      const { promisify } = await import('util');
      const execAsync = promisify(exec);
      
      // Test upstream
      console.log(chalk.blue('\nScanning upstream image...'));
      try {
        const { stdout: upstreamOut } = await execAsync(
          `trivy image --quiet --severity HIGH,CRITICAL --format json ${image.upstream_image}`,
          { timeout: 60000 }
        );
        const results = JSON.parse(upstreamOut);
        let vulnCount = 0;
        results.Results?.forEach(r => {
          vulnCount += r.Vulnerabilities?.length || 0;
        });
        console.log(chalk.green(`✓ Upstream scan successful: ${vulnCount} HIGH/CRITICAL vulnerabilities`));
      } catch (error) {
        console.log(chalk.red(`✗ Upstream scan failed: ${error.message}`));
      }
      
      // Test RIC
      if (!options.simulate) {
        console.log(chalk.blue('\nScanning RIC image...'));
        try {
          const { stdout: ricOut } = await execAsync(
            `trivy image --quiet --severity HIGH,CRITICAL --format json ${image.ric_image}`,
            { timeout: 60000 }
          );
          const results = JSON.parse(ricOut);
          let vulnCount = 0;
          results.Results?.forEach(r => {
            vulnCount += r.Vulnerabilities?.length || 0;
          });
          console.log(chalk.green(`✓ RIC scan successful: ${vulnCount} HIGH/CRITICAL vulnerabilities`));
        } catch (error) {
          console.log(chalk.yellow(`⚠ RIC scan failed (image may not exist): ${error.message}`));
          console.log(chalk.gray('  Try with --simulate flag or check image availability'));
        }
      } else {
        console.log(chalk.yellow('⚠ Skipping RIC scan (simulation mode)'));
      }
      
    } catch (error) {
      console.error(chalk.red(`Test failed: ${error.message}`));
      process.exit(1);
    }
  });

// Batch import command
program
  .command('import')
  .description('Import images from a JSON file')
  .requiredOption('-f, --file <path>', 'Path to JSON file')
  .action(async (options) => {
    const fs = await import('fs/promises');
    const spinner = ora('Importing images...').start();
    
    try {
      const content = await fs.readFile(options.file, 'utf8');
      const images = JSON.parse(content);
      
      if (!Array.isArray(images)) {
        throw new Error('File must contain an array of images');
      }
      
      let success = 0;
      let failed = 0;
      
      for (const image of images) {
        try {
          const { error } = await supabase
            .from('image_registry')
            .insert({
              image_name: image.name,
              ric_image: image.ric,
              upstream_image: image.upstream,
              image_type: image.type || 'custom',
              is_active: image.active !== false
            });
          
          if (error) throw error;
          success++;
        } catch (error) {
          console.log(chalk.red(`\n  Failed to import ${image.name}: ${error.message}`));
          failed++;
        }
      }
      
      spinner.succeed(chalk.green(`Imported ${success} images, ${failed} failed`));
    } catch (error) {
      spinner.fail(chalk.red(`Import failed: ${error.message}`));
      process.exit(1);
    }
  });

program.parse();
